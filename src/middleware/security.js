import helmet from "helmet";
import env from "../config/env.js";

/**
 * LEARN: security headers tell the BROWSER how strictly to treat our pages.
 *  - Content-Security-Policy: which scripts/forms/frames are allowed. Our pages
 *    have no scripts at all, so even if an XSS bug slipped in, the browser refuses to run it.
 *  - frame-ancestors 'none': nobody may embed our login/consent page in an iframe.
 *    Otherwise a malicious site could overlay invisible frames and trick the user
 *    into clicking "Approve" (clickjacking).
 *  - Strict-Transport-Security (HSTS): "only ever talk HTTPS to this host".
 *    Production only; on http://localhost it would be meaningless.
 *  - X-Content-Type-Options, Referrer-Policy, no X-Powered-By: less information leaked.
 *
 * Two helmet defaults are overridden on purpose:
 *  - form-action: browsers apply it to the REDIRECT that follows a form POST. After
 *    the user clicks "Approve" we redirect to the client app (another origin), which
 *    'self' would block.
 *  - upgrade-insecure-requests: breaks plain-http local development.
 */
export const securityHeaders = helmet({
    contentSecurityPolicy: {
        useDefaults: true,
        directives: {
            "form-action": null,
            "frame-ancestors": ["'none'"],
            // Client logos on the login/consent pages (images only, never scripts).
            "img-src": ["'self'", "data:", "https:"],
            "upgrade-insecure-requests": env.isProduction ? [] : null,
        },
    },
    // Same rule as frame-ancestors 'none', for older browsers that only know X-Frame-Options.
    frameguard: { action: "deny" },
    strictTransportSecurity: env.isProduction
        ? { maxAge: 15_552_000, includeSubDomains: true }
        : false,
});

/**
 * Pages and responses on these routes contain credentials, codes or tokens.
 * `no-store` keeps them out of browser/proxy caches and the back/forward cache.
 */
export function noStore(_req, res, next) {
    res.set("Cache-Control", "no-store");
    res.set("Pragma", "no-cache");
    next();
}
