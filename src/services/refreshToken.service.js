
import { randomBytes } from "node:crypto";
import { sha256Hex } from "../utils/crypto.js";
import prisma from "../config/prisma.js";

const ACCESS_TOKEN_TTL_SECONDS = 60 * 60;
const REFRESH_TOKEN_TTL_DAYS = 30;

const hashToken = sha256Hex;

function generateToken() {
  return randomBytes(32).toString("base64url");
}

function getRefreshExpiry() {
  const expiry = new Date();
  expiry.setDate(expiry.getDate() + REFRESH_TOKEN_TTL_DAYS);
  return expiry;
}

// Call this when issuing the initial authorization-code response.
export async function createRefreshToken(
  tx,
  { userId, oauthClientId, scopes, familyId = randomBytes(16).toString("hex") }
) {
  const rawToken = generateToken();

  await tx.refreshToken.create({
    data: {
      tokenHash: hashToken(rawToken),
      familyId,
      userId,
      oauthClientId,
      scopes,
      expiresAt: getRefreshExpiry(),
    },
  });

  return rawToken;
}

// Call this only after the OAuth client has been authenticated.
export async function rotateRefreshToken(rawToken, authenticatedClientId) {
  const now = new Date();
  const tokenHash = hashToken(rawToken);

  const rawAccessToken = generateToken();
  const rawRefreshToken = generateToken();

  const result = await prisma.$transaction(async (tx) => {
    const oldToken = await tx.refreshToken.findUnique({
      where: { tokenHash },
    });

    if (!oldToken || oldToken.oauthClientId !== authenticatedClientId) {
      return { error: "invalid_grant" };
    }

    // A previously consumed token being reused indicates possible replay.
    if (oldToken.usedAt) {
      await tx.refreshToken.updateMany({
        where: {
          familyId: oldToken.familyId,
          revokedAt: null,
        },
        data: { revokedAt: now },
      });

      return { error: "invalid_grant" };
    }

    if (oldToken.revokedAt || oldToken.expiresAt <= now) {
      return { error: "invalid_grant" };
    }

    // Only one request can consume this refresh token successfully.
    const consumed = await tx.refreshToken.updateMany({
      where: {
        id: oldToken.id,
        usedAt: null,
        revokedAt: null,
        expiresAt: { gt: now },
      },
      data: {
        usedAt: now,
        revokedAt: now,
      },
    });

    if (consumed.count !== 1) {
      await tx.refreshToken.updateMany({
        where: {
          familyId: oldToken.familyId,
          revokedAt: null,
        },
        data: { revokedAt: now },
      });

      return { error: "invalid_grant" };
    }

    const accessExpiresAt = new Date(
      now.getTime() + ACCESS_TOKEN_TTL_SECONDS * 1000
    );

    await tx.accessToken.create({
      data: {
        tokenHash: hashToken(rawAccessToken),
        userId: oldToken.userId,
        oauthClientId: oldToken.oauthClientId,
        scopes: oldToken.scopes,
        expiresAt: accessExpiresAt,
      },
    });

    await tx.refreshToken.create({
      data: {
        tokenHash: hashToken(rawRefreshToken),
        familyId: oldToken.familyId,
        userId: oldToken.userId,
        oauthClientId: oldToken.oauthClientId,
        scopes: oldToken.scopes,
        expiresAt: getRefreshExpiry(),
      },
    });

    return {
      accessToken: rawAccessToken,
      refreshToken: rawRefreshToken,
      expiresIn: ACCESS_TOKEN_TTL_SECONDS,
      scopes: oldToken.scopes,
      userId: oldToken.userId,
    };
  });

  if (result.error) {
    const error = new Error(result.error);
    error.oauthError = result.error;
    throw error;
  }

  return result;
}
