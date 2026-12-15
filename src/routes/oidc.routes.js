import { Router } from "express";
import env from "../config/env.js";
import keyStore from "../config/keys.js";
import { requireAccessToken } from "../middleware/requireAccessToken.js";
import { userClaims } from "../services/idToken.service.js";

const oidcRoutes = Router();

const base = env.PUBLIC_BASE_URL;

/**
 * LEARN (discovery): instead of every project hard-coding our URLs, we publish ONE
 * well-known document describing the server: where to send users, where to swap
 * codes, where the public keys are, what we support. A generic OpenID Connect library
 * only needs the issuer address, fetches this, and configures itself.
 */
const discoveryDocument = {
    issuer: base,
    authorization_endpoint: `${base}/oauth/authorize`,
    token_endpoint: `${base}/oauth/token`,
    userinfo_endpoint: `${base}/oauth/userinfo`,
    jwks_uri: `${base}/oauth/jwks`,
    revocation_endpoint: `${base}/oauth/revoke`,
    introspection_endpoint: `${base}/oauth/introspect`,

    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: [keyStore.alg],
    scopes_supported: ["openid", "profile", "email", "offline_access"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
    revocation_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
    introspection_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
    claims_supported: ["sub", "iss", "aud", "exp", "iat", "nonce", "at_hash", "email", "email_verified", "name", "picture"],
};

oidcRoutes.get("/.well-known/openid-configuration", (_req, res) => {
    res.set("Cache-Control", "public, max-age=3600");
    res.json(discoveryDocument);
});

// Public keys are meant to be cached and fetched by anyone.
oidcRoutes.get("/oauth/jwks", (_req, res) => {
    res.set("Cache-Control", "public, max-age=3600");
    res.json({ keys: keyStore.publicJwks() });
});

/**
 * UserInfo: "given this access token, tell me about the user", limited to the claims
 * the user approved (scopes). Requires the `openid` scope.
 */
function userInfo(req, res) {
    res.json(userClaims(req.authUser, req.auth.scopes));
}

oidcRoutes.get("/oauth/userinfo", requireAccessToken(["openid"]), userInfo);
oidcRoutes.post("/oauth/userinfo", requireAccessToken(["openid"]), userInfo);

export default oidcRoutes;
