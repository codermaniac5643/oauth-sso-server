import prisma from "../config/prisma.js";

/**
 * LEARN (CORS): browsers forbid a web page from reading responses from a DIFFERENT
 * origin (scheme + host + port) unless that server opts in with
 * `Access-Control-Allow-Origin`. Before a "non-simple" request (JSON, Authorization
 * header...) the browser first sends an OPTIONS "preflight" asking permission.
 * CORS is enforced by the BROWSER only; it does not stop curl or other servers. It
 * decides which web pages may use our API on behalf of a user.
 *
 * Two policies:
 *  - publicCors: anyone may read (discovery, JWKS, userinfo, /api/me). These need no
 *    cookies; the Bearer token is the credential, so "any origin" is safe.
 *  - clientOriginsCors: only origins of REGISTERED, enabled client apps (derived from their
 *    redirect URIs) may call /oauth/token and /oauth/revoke from a browser. This is what
 *    lets a browser-only (SPA) app using PKCE log in.
 * Cookies are never allowed cross-origin: we never send Access-Control-Allow-Credentials.
 */
const PREFLIGHT_HEADERS = "Authorization, Content-Type";

function sendPreflight(res, methods) {
    res.set("Access-Control-Allow-Methods", methods);
    res.set("Access-Control-Allow-Headers", PREFLIGHT_HEADERS);
    res.set("Access-Control-Max-Age", "600");
    return res.status(204).end();
}

export function publicCors(req, res, next) {
    res.set("Access-Control-Allow-Origin", "*");
    res.set("Cross-Origin-Resource-Policy", "cross-origin");

    if (req.method === "OPTIONS") {
        return sendPreflight(res, "GET, POST, OPTIONS");
    }

    return next();
}

// Origins of all enabled clients, cached briefly so every preflight doesn't hit the database.
const CACHE_TTL_MS = 30_000;
let originCache = { origins: new Set(), loadedAt: 0 };

/** Call after a client is created, changed, enabled or disabled. */
export function clearOriginCache() {
    originCache = { origins: new Set(), loadedAt: 0 };
}

async function allowedOrigins() {
    if (Date.now() - originCache.loadedAt < CACHE_TTL_MS) {
        return originCache.origins;
    }

    const clients = await prisma.oAuthClient.findMany({
        where: { disabledAt: null },
        select: { redirectUris: true },
    });

    const origins = new Set();

    for (const client of clients) {
        for (const uri of client.redirectUris) {
            try {
                origins.add(new URL(uri).origin);
            } catch {
                // a malformed stored URI simply contributes nothing
            }
        }
    }

    originCache = { origins, loadedAt: Date.now() };
    return origins;
}

export async function clientOriginsCors(req, res, next) {
    try {
        const origin = req.get("origin");

        if (!origin) {
            return next(); // not a browser cross-origin call (curl, another server)
        }

        res.vary("Origin"); // the answer depends on who asks, so caches must key on it

        if ((await allowedOrigins()).has(origin)) {
            res.set("Access-Control-Allow-Origin", origin);
            res.set("Cross-Origin-Resource-Policy", "cross-origin");

            if (req.method === "OPTIONS") {
                return sendPreflight(res, "POST, OPTIONS");
            }

            return next();
        }

        // Unknown origin: answer the preflight WITHOUT permission headers, so the browser blocks it.
        if (req.method === "OPTIONS") {
            return res.status(204).end();
        }

        return next();
    } catch (error) {
        return next(error);
    }
}
