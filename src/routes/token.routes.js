import { Router } from "express";
import { randomBytes } from "node:crypto";

import prisma from "../config/prisma.js";
import { sha256Hex } from "../utils/crypto.js";
import { isValidCodeVerifier, verifyPkce } from "../utils/pkce.js";
import { issueIdToken } from "../services/idToken.service.js";
import { authenticateClient } from "../services/clientAuth.service.js";
import {
    createRefreshToken,
    rotateRefreshToken,
} from "../services/refreshToken.service.js";

const tokenRoutes = Router();

const ACCESS_TOKEN_TTL_SECONDS = 60 * 60;

function oauthError(res, status, error, description) {
    return res.status(status).json({
        error,
        ...(description ? { error_description: description } : {}),
    });
}

function noStore(res) {
    // Token responses must never be cached (RFC 6749 §5.1).
    res.set("Cache-Control", "no-store");
    res.set("Pragma", "no-cache");
}

/**
 * LEARN: ONE endpoint, several "grant types". The client says which one it is
 * using with `grant_type`, and each grant needs different parameters:
 *   authorization_code -> code, redirect_uri, code_verifier
 *   refresh_token      -> refresh_token
 * Phase 1 fix: the old code demanded the authorization_code parameters for
 * EVERY request, so refresh requests were rejected before reaching their branch.
 * Now we authenticate the client first, then dispatch on grant_type.
 */

tokenRoutes.post("/token", async (req, res, next) => {
    try {
        const grantType = req.body?.grant_type;

        if (grantType !== "authorization_code" && grantType !== "refresh_token") {
            return oauthError(
                res, 400, "unsupported_grant_type",
                "Supported grants: authorization_code, refresh_token"
            );
        }

        const auth = await authenticateClient(req, "oauth-token");

        if (auth.error) {
            if (auth.challenge) res.set("WWW-Authenticate", auth.challenge);
            return oauthError(res, auth.status, auth.error);
        }

        // A client may only use grants it was registered for.
        if (!auth.client.grantTypes.includes(grantType)) {
            return oauthError(res, 400, "unauthorized_client");
        }

        return grantType === "authorization_code"
            ? await handleAuthorizationCode(req, res, auth.client)
            : await handleRefreshToken(req, res, auth.client);
    } catch (error) {
        next(error);
    }
});

async function buildIdToken({ userId, client, scopes, nonce, accessToken }) {
    const user = await prisma.user.findUnique({ where: { id: userId } });

    return issueIdToken({ user, client, scopes, nonce, accessToken });
}

async function handleAuthorizationCode(req, res, client) {
    const {
        code,
        redirect_uri: redirectUri,
        code_verifier: codeVerifier,
    } = req.body;

    if (
        typeof code !== "string" ||
        typeof redirectUri !== "string" ||
        !isValidCodeVerifier(codeVerifier)
    ) {
        return oauthError(res, 400, "invalid_request");
    }

    const codeHash = sha256Hex(code);
    const accessToken = randomBytes(32).toString("base64url");
    const now = new Date();
    const accessExpiresAt = new Date(now.getTime() + ACCESS_TOKEN_TTL_SECONDS * 1000);

    const result = await prisma.$transaction(async (tx) => {
        const authorizationCode = await tx.authorizationCode.findUnique({
            where: { codeHash },
        });

        // Every failure looks the same ("invalid_grant") so an attacker learns nothing.
        if (
            !authorizationCode ||
            authorizationCode.oauthClientId !== client.id ||
            authorizationCode.redirectUri !== redirectUri ||
            authorizationCode.usedAt !== null ||
            authorizationCode.expiresAt <= now ||
            authorizationCode.codeChallengeMethod !== "S256" ||
            !verifyPkce(codeVerifier, authorizationCode.codeChallenge)
        ) {
            return { error: "invalid_grant" };
        }

        // Atomically mark the code used: if two requests race, only one gets count === 1.
        const consumed = await tx.authorizationCode.updateMany({
            where: { id: authorizationCode.id, usedAt: null, expiresAt: { gt: now } },
            data: { usedAt: now },
        });

        if (consumed.count !== 1) {
            return { error: "invalid_grant" };
        }

        // LEARN: refresh tokens are only issued when the user approved the
        // special `offline_access` scope AND the client is allowed the grant.
        let rawRefreshToken = null;

        if (
            authorizationCode.scopes.includes("offline_access") &&
            client.grantTypes.includes("refresh_token")
        ) {
            rawRefreshToken = await createRefreshToken(tx, {
                userId: authorizationCode.userId,
                oauthClientId: authorizationCode.oauthClientId,
                scopes: authorizationCode.scopes,
            });
        }

        await tx.accessToken.create({
            data: {
                tokenHash: sha256Hex(accessToken),
                userId: authorizationCode.userId,
                oauthClientId: client.id,
                scopes: authorizationCode.scopes,
                expiresAt: accessExpiresAt,
            },
        });

        return {
            scopes: authorizationCode.scopes,
            rawRefreshToken,
            userId: authorizationCode.userId,
            nonce: authorizationCode.nonce,
        };
    });

    if (result.error) {
        return oauthError(res, 400, "invalid_grant");
    }

    // LEARN: the `openid` scope is what turns OAuth into OpenID Connect: the
    // response then also carries a signed id_token saying WHO logged in.
    const idToken = result.scopes.includes("openid")
        ? await buildIdToken({
            userId: result.userId,
            client,
            scopes: result.scopes,
            nonce: result.nonce,
            accessToken,
        })
        : null;

    noStore(res);

    return res.json({
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: ACCESS_TOKEN_TTL_SECONDS,
        scope: result.scopes.join(" "),
        ...(idToken ? { id_token: idToken } : {}),
        ...(result.rawRefreshToken ? { refresh_token: result.rawRefreshToken } : {}),
    });
}

async function handleRefreshToken(req, res, client) {
    const refreshToken = req.body.refresh_token;

    if (typeof refreshToken !== "string" || !refreshToken) {
        return oauthError(res, 400, "invalid_request", "refresh_token is required");
    }

    try {
        // client.id is the AUTHENTICATED client: a refresh token can only be
        // redeemed by the client it was issued to.
        const result = await rotateRefreshToken(refreshToken, client.id);

        // OIDC: a refresh may also return a fresh id_token (no nonce on refresh).
        const idToken = result.scopes.includes("openid")
            ? await buildIdToken({
                userId: result.userId,
                client,
                scopes: result.scopes,
                nonce: null,
                accessToken: result.accessToken,
            })
            : null;

        noStore(res);

        return res.json({
            access_token: result.accessToken,
            token_type: "Bearer",
            expires_in: result.expiresIn,
            refresh_token: result.refreshToken,
            scope: result.scopes.join(" "),
            ...(idToken ? { id_token: idToken } : {}),
        });
    } catch (error) {
        // Only "expected" OAuth failures become invalid_grant; real bugs/DB
        // errors must surface as 500 instead of being silently masked.
        if (error.oauthError) {
            return oauthError(res, 400, "invalid_grant", "The refresh token is invalid or expired");
        }

        throw error;
    }
}

export default tokenRoutes;
