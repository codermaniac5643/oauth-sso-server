import { sha256Hex } from "../utils/crypto.js";
import prisma from "../config/prisma.js";

export function requireAccessToken(requiredScopes = []) {
    return async function (req, res, next) {
        try {
            const authorization = req.get("authorization");

            const match = /^Bearer\s+([A-Za-z0-9_-]+)$/i.exec(
                authorization ?? ""
            );

            if (!match) {
                res.set("WWW-Authenticate", 'Bearer realm="api"');

                return res.status(401).json({
                    error: "unauthorized",
                    message: "A valid Bearer access token is required",
                });
            }

            const accessToken = match[1];

            // Hash the submitted token before searching the database.
            const tokenHash = sha256Hex(accessToken);

            const token = await prisma.accessToken.findUnique({
                where: { tokenHash },
                include: {
                    client: { select: { disabledAt: true } },
                    user: {
                        select: {
                            id: true,
                            email: true,
                            emailVerified: true,
                            name: true,
                            avatarUrl: true,
                            createdAt: true,
                        },
                    },
                },
            });

            if (
                !token ||
                token.client.disabledAt !== null ||
                token.revokedAt !== null ||
                token.expiresAt <= new Date()
            ) {
                res.set(
                    "WWW-Authenticate",
                    'Bearer error="invalid_token"'
                );

                return res.status(401).json({
                    error: "invalid_token",
                    message: "The access token is invalid, expired, or revoked",
                });
            }

            // Verify the token has all scopes required by this endpoint.
            const hasRequiredScopes = requiredScopes.every((scope) =>
                token.scopes.includes(scope)
            );

            if (!hasRequiredScopes) {
                res.set(
                    "WWW-Authenticate",
                    `Bearer error="insufficient_scope", scope="${requiredScopes.join(" ")}"`
                );

                return res.status(403).json({
                    error: "insufficient_scope",
                    message: "The access token does not have the required permissions",
                });
            }

            // Make the authenticated identity available to downstream routes.
            req.auth = {
                userId: token.userId,
                clientId: token.oauthClientId,
                tokenId: token.id,
                scopes: token.scopes,
            };

            req.authUser = token.user;

            return next();
        } catch (error) {
            return next(error);
        }
    };
}