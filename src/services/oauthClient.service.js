import { randomBytes, scrypt as scryptCallback } from "node:crypto";
import { promisify } from "node:util";
import prisma from "../config/prisma.js";

const scrypt = promisify(scryptCallback);

async function hashSecret(secret) {
  const salt = randomBytes(16).toString("hex");
  const derivedKey = await scrypt(secret, salt, 64);

  return `${salt}:${derivedKey.toString("hex")}`;
}

const ALLOWED_GRANT_TYPES = ["authorization_code", "refresh_token"];
const ALLOWED_SCOPES = ["openid", "profile", "email", "offline_access"];
const ALLOWED_LOGIN_METHODS = ["password", "google", "github"];

// What admin endpoints may return about a client (never the secret hash).
const CLIENT_SELECT = {
  id: true,
  clientId: true,
  name: true,
  redirectUris: true,
  grantTypes: true,
  scopes: true,
  isConfidential: true,
  isFirstParty: true,
  allowedProviders: true,
  logoUrl: true,
  homepageUrl: true,
  disabledAt: true,
  createdAt: true,
  updatedAt: true,
};

export class ClientValidationError extends Error {}

function fail(message) {
  throw new ClientValidationError(message);
}

function validateName(name) {
  if (typeof name !== "string" || !name.trim() || name.length > 100) {
    fail("name must be a non-empty string of at most 100 characters");
  }
  return name.trim();
}

function validateRedirectUris(redirectUris) {
  if (
    !Array.isArray(redirectUris) ||
    redirectUris.length === 0 ||
    !redirectUris.every((uri) => typeof uri === "string" && uri.length > 0)
  ) {
    fail("redirectUris must be a non-empty array of strings");
  }

  for (const uri of redirectUris) {
    let parsed;

    try {
      parsed = new URL(uri);
    } catch {
      fail("Every redirect URI must be a valid URL");
    }

    // Local HTTP is allowed for development; production clients
    // must use HTTPS, apart from permitted loopback redirect URIs.
    const isLoopback =
      ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);

    if (
      parsed.protocol !== "https:" &&
      !(process.env.NODE_ENV !== "production" && isLoopback &&
        parsed.protocol === "http:")
    ) {
      fail("Redirect URIs must use HTTPS");
    }

    if (parsed.username || parsed.password || parsed.hash) {
      fail("Redirect URIs cannot contain credentials or fragments");
    }
  }

  return redirectUris;
}

function validateGrantTypes(grantTypes) {
  if (!Array.isArray(grantTypes)) fail("grantTypes must be an array");

  if (!grantTypes.every((grant) => ALLOWED_GRANT_TYPES.includes(grant))) {
    fail("Unsupported grant type");
  }

  // A refresh token is only ever obtained through an authorization code.
  if (grantTypes.includes("refresh_token") && !grantTypes.includes("authorization_code")) {
    fail("refresh_token grant requires authorization_code grant");
  }

  return grantTypes;
}

function validateScopes(scopes) {
  if (!Array.isArray(scopes)) fail("scopes must be an array");

  if (!scopes.every((scope) => ALLOWED_SCOPES.includes(scope))) {
    fail("Unsupported scope");
  }

  return scopes;
}

function validateAllowedProviders(allowedProviders) {
  if (
    !Array.isArray(allowedProviders) ||
    !allowedProviders.every((method) => ALLOWED_LOGIN_METHODS.includes(method))
  ) {
    fail(`allowedProviders must be an array of: ${ALLOWED_LOGIN_METHODS.join(", ")}`);
  }

  return [...new Set(allowedProviders)];
}

// logoUrl / homepageUrl are shown on our pages, so only https URLs (or null).
function validateOptionalUrl(value, field) {
  if (value === null) return null;

  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    fail(`${field} must be a valid https URL or null`);
  }

  if (parsed.protocol !== "https:" || value.length > 2048) {
    fail(`${field} must be a valid https URL or null`);
  }

  return value;
}

function validateBoolean(value, field) {
  if (typeof value !== "boolean") fail(`${field} must be a boolean`);
  return value;
}

function newSecret() {
  return randomBytes(32).toString("base64url");
}

export async function registerOAuthClient({
  name,
  redirectUris,
  grantTypes,
  scopes,
  isConfidential = true,
  isFirstParty = false,
  allowedProviders = [],
  logoUrl = null,
  homepageUrl = null,
}) {
  const data = {
    name: validateName(name),
    redirectUris: validateRedirectUris(redirectUris),
    grantTypes: validateGrantTypes(grantTypes),
    scopes: validateScopes(scopes),
    isConfidential: validateBoolean(isConfidential, "isConfidential"),
    isFirstParty: validateBoolean(isFirstParty, "isFirstParty"),
    allowedProviders: validateAllowedProviders(allowedProviders),
    logoUrl: validateOptionalUrl(logoUrl, "logoUrl"),
    homepageUrl: validateOptionalUrl(homepageUrl, "homepageUrl"),
  };

  const clientSecret = data.isConfidential ? newSecret() : null;

  const client = await prisma.oAuthClient.create({
    data: {
      ...data,
      clientId: randomBytes(24).toString("base64url"),
      clientSecretHash: clientSecret ? await hashSecret(clientSecret) : null,
    },
    select: CLIENT_SELECT,
  });

  return {
    client,
    clientSecret, // Returned once; never stored in plaintext.
  };
}

export function listOAuthClients() {
  return prisma.oAuthClient.findMany({
    select: CLIENT_SELECT,
    orderBy: { createdAt: "asc" },
  });
}

export function getOAuthClient(clientId) {
  return prisma.oAuthClient.findUnique({
    where: { clientId },
    select: CLIENT_SELECT,
  });
}

const UPDATE_VALIDATORS = {
  name: validateName,
  redirectUris: validateRedirectUris,
  grantTypes: validateGrantTypes,
  scopes: validateScopes,
  allowedProviders: validateAllowedProviders,
  isFirstParty: (v) => validateBoolean(v, "isFirstParty"),
  logoUrl: (v) => validateOptionalUrl(v, "logoUrl"),
  homepageUrl: (v) => validateOptionalUrl(v, "homepageUrl"),
};

/**
 * Partial update. Only the fields in UPDATE_VALIDATORS can change; anything
 * else (clientId, isConfidential, secret...) is rejected, not silently ignored.
 * Returns null when the client does not exist.
 */
export async function updateOAuthClient(clientId, changes) {
  if (typeof changes !== "object" || changes === null || Array.isArray(changes)) {
    fail("Request body must be a JSON object");
  }

  const data = {};

  for (const [field, value] of Object.entries(changes)) {
    if (!UPDATE_VALIDATORS[field]) fail(`Field "${field}" cannot be updated`);
    data[field] = UPDATE_VALIDATORS[field](value);
  }

  if (Object.keys(data).length === 0) fail("No changes given");

  const existing = await prisma.oAuthClient.findUnique({ where: { clientId } });
  if (!existing) return null;

  // Cross-field rules must hold for the RESULT, not just the changed fields.
  validateGrantTypes(data.grantTypes ?? existing.grantTypes);

  return prisma.oAuthClient.update({
    where: { clientId },
    data,
    select: CLIENT_SELECT,
  });
}

/** Issues a new secret; the old one stops working immediately. */
export async function rotateClientSecret(clientId) {
  const existing = await prisma.oAuthClient.findUnique({ where: { clientId } });
  if (!existing) return null;

  if (!existing.isConfidential) {
    fail("Public clients have no secret to rotate");
  }

  const clientSecret = newSecret();

  await prisma.oAuthClient.update({
    where: { clientId },
    data: { clientSecretHash: await hashSecret(clientSecret) },
  });

  return { clientId, clientSecret }; // shown once
}

/** Disabling blocks new logins and token use; enabling reverses it. */
export async function setClientDisabled(clientId, disabled) {
  const existing = await prisma.oAuthClient.findUnique({ where: { clientId } });
  if (!existing) return null;

  return prisma.oAuthClient.update({
    where: { clientId },
    data: { disabledAt: disabled ? new Date() : null },
    select: CLIENT_SELECT,
  });
}
