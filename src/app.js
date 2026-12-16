import "./config/env.js"; // must be first: loads and validates environment variables

import express from "express";
import sessionMiddleware from "./config/session.js";
import authRoutes from "./routes/auth.routes.js";
import socialRoutes from "./routes/social.routes.js";
import oauthClientRoutes from "./routes/oauthClient.routes.js";
import authorizationRoutes from "./routes/authorization.routes.js";
import tokenRoutes from "./routes/token.routes.js";
import resourceRoutes from "./routes/resource.routes.js";
import revocationRoutes from "./routes/revocation.routes.js";
import emailAccountRoutes from "./routes/emailAccount.routes.js";
import mfaRoutes from "./routes/mfa.routes.js";
import oidcRoutes from "./routes/oidc.routes.js";
import introspectionRoutes from "./routes/introspection.routes.js";
import { clientOriginsCors, publicCors } from "./middleware/cors.js";
import { errorHandler, notFoundHandler } from "./middleware/errorHandler.js";
import { securityHeaders, noStore } from "./middleware/security.js";
import {
    adminLimiter,
    emailIpLimiter,
    emailTargetLimiter,
    mfaLimiter,
    authorizeLimiter,
    loginAccountLimiter,
    loginIpLimiter,
    registerLimiter,
    socialLimiter,
    tokenLimiter,
} from "./middleware/rateLimit.js";
import env from "./config/env.js";
import { getProvider } from "./providers/index.js";

/**
 * LEARN: Building the app separately from listening on a port lets tests
 * import `app` and send requests to it without starting a real server.
 */
const app = express();

// Behind a reverse proxy, read the real client IP (see config/env.js).
if (env.TRUST_PROXY) {
    app.set("trust proxy", env.TRUST_PROXY);
}

app.use(securityHeaders);

// Small body limits: auth endpoints only receive tiny form/JSON payloads.
app.use(express.urlencoded({ extended: false, limit: "10kb" }));
app.use(express.json({ limit: "10kb" }));

// CORS: lets BROWSER apps on other origins call us (see middleware/cors.js).
//  - public, read-only endpoints: any origin
//  - token/revoke: only origins of registered clients
//  - introspect + admin API: never (server-to-server only)
app.use(["/.well-known", "/oauth/jwks", "/oauth/userinfo", "/api/me"], publicCors);
app.use(["/oauth/token", "/oauth/revoke"], clientOriginsCors);

// Rate limits run BEFORE the session middleware, so blocked requests never hit the database.
app.post("/auth/login", loginIpLimiter, loginAccountLimiter);
app.post("/auth/register", registerLimiter);
app.post("/auth/mfa", mfaLimiter);
app.post("/auth/forgot-password", emailIpLimiter, emailTargetLimiter);
app.post("/auth/verify-email/send", emailIpLimiter);
// (only for real providers, so /auth/login and /auth/account page views are not counted)
const forProviders = (limiter) => (req, res, next) =>
    getProvider(req.params.provider) ? limiter(req, res, next) : next();
app.get("/auth/:provider", forProviders(socialLimiter));
app.get("/auth/:provider/callback", forProviders(socialLimiter));
app.get("/oauth/authorize", authorizeLimiter);
app.post("/oauth/token", tokenLimiter);
app.post("/oauth/revoke", tokenLimiter);
app.post("/oauth/introspect", tokenLimiter);
app.use("/api/oauth/clients", adminLimiter);

// Responses here carry credentials/tokens: never cache them.
app.use(["/auth", "/oauth", "/api"], noStore);

app.use(sessionMiddleware);

app.get("/health", (_req, res) => {
    res.json({ status: "ok" });
});

app.use(oidcRoutes);                             // /.well-known/openid-configuration, /oauth/jwks, /oauth/userinfo
app.use("/auth", mfaRoutes);                     // two-step verification
app.use("/auth", emailAccountRoutes);            // forgot/reset password, verify email
app.use("/auth", authRoutes);                    // user-facing login / register / account
app.use("/auth", socialRoutes);                  // /auth/google, /auth/google/callback
app.use("/api/oauth/clients", oauthClientRoutes); // admin: register client apps
app.use("/oauth", authorizationRoutes);          // /authorize, /consent
app.use("/oauth", tokenRoutes);                  // /token
app.use("/oauth", revocationRoutes);             // /revoke
app.use("/oauth", introspectionRoutes);          // /introspect
app.use("/api", resourceRoutes);                 // protected API (needs access token)

// Must be registered last.
app.use(notFoundHandler);
app.use(errorHandler);

export default app;
