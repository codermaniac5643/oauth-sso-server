import { Router } from "express";

import env from "../config/env.js";
import prisma from "../config/prisma.js";
import { sha256Hex } from "../utils/crypto.js";
import { authenticateClient } from "../services/clientAuth.service.js";

const introspectionRoutes = Router();

const toEpoch = (date) => Math.floor(date.getTime() / 1000);

/**
 * LEARN (RFC 7662, token introspection): an access token is just a random string, so a
 * project's BACKEND cannot tell by looking whether it is real, expired or revoked. It asks
 * us: "is this token valid, and who is it for?". The answer is either
 *     { "active": false }                       (unknown, expired, revoked, or not yours)
 *     { "active": true, "sub": ..., "scope": ... }
 * Rules:
 *  - The caller must authenticate as a client (same client_id/secret as the token endpoint).
 *  - A client can only inspect tokens issued to ITSELF: otherwise any client could use us
 *    to look up other projects' users.
 *  - Every "no" looks identical, so the endpoint can't be used to probe which tokens exist.
 */
introspectionRoutes.post("/introspect", async (req, res, next) => {
    try {
        const token = req.body?.token;

        if (typeof token !== "string" || !token) {
            return res.status(400).json({ error: "invalid_request" });
        }

        const auth = await authenticateClient(req, "oauth-introspect");

        if (auth.error) {
            if (auth.challenge) res.set("WWW-Authenticate", auth.challenge);
            return res.status(auth.status).json({ error: auth.error });
        }

        const { client } = auth;
        const tokenHash = sha256Hex(token);
        const now = new Date();

        res.set("Cache-Control", "no-store");
        res.set("Pragma", "no-cache");

        const accessToken = await prisma.accessToken.findFirst({
            where: { tokenHash, oauthClientId: client.id },
        });

        if (accessToken) {
            if (accessToken.revokedAt || accessToken.expiresAt <= now) {
                return res.json({ active: false });
            }

            return res.json({
                active: true,
                scope: accessToken.scopes.join(" "),
                client_id: client.clientId,
                token_type: "Bearer",
                sub: accessToken.userId,
                iss: env.PUBLIC_BASE_URL,
                iat: toEpoch(accessToken.createdAt),
                exp: toEpoch(accessToken.expiresAt),
            });
        }

        const refreshToken = await prisma.refreshToken.findFirst({
            where: { tokenHash, oauthClientId: client.id },
        });

        // A refresh token that was already rotated (usedAt) or revoked is no longer valid.
        if (
            refreshToken &&
            !refreshToken.usedAt &&
            !refreshToken.revokedAt &&
            refreshToken.expiresAt > now
        ) {
            return res.json({
                active: true,
                scope: refreshToken.scopes.join(" "),
                client_id: client.clientId,
                token_type: "refresh_token",
                sub: refreshToken.userId,
                iss: env.PUBLIC_BASE_URL,
                iat: toEpoch(refreshToken.createdAt),
                exp: toEpoch(refreshToken.expiresAt),
            });
        }

        return res.json({ active: false });
    } catch (error) {
        return next(error);
    }
});

export default introspectionRoutes;
