import "dotenv/config";

/**
 * LEARN: "Fail fast". A server that boots with a missing secret may run for
 * hours before something breaks in a confusing way (or worse, runs insecurely).
 * We validate configuration once at startup and refuse to start if it is wrong.
 */
const REQUIRED = ["DATABASE_URL", "SESSION_SECRET", "ADMIN_API_KEY"];
const MIN_SECRET_LENGTH = 32;

const missing = REQUIRED.filter((name) => !process.env[name]);

if (missing.length > 0) {
    throw new Error(
        `Missing required environment variables: ${missing.join(", ")}. ` +
        "Copy .env.example to .env and fill them in."
    );
}

for (const name of ["SESSION_SECRET", "ADMIN_API_KEY"]) {
    if (process.env[name].length < MIN_SECRET_LENGTH) {
        throw new Error(
            `${name} must be at least ${MIN_SECRET_LENGTH} characters ` +
            "(generate one with: openssl rand -hex 32)"
        );
    }
}

const PORT = Number(process.env.PORT) || 3000;

// Public address of THIS server. Google/GitHub redirect users back to it, so
// it must match what you registered in their consoles exactly.
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || `http://localhost:${PORT}`)
    .replace(/\/+$/, "");

// A provider is enabled only when BOTH its id and secret are set.
// Setting just one is almost certainly a typo, so fail loudly.
function providerCredentials(prefix) {
    const clientId = process.env[`${prefix}_CLIENT_ID`];
    const clientSecret = process.env[`${prefix}_CLIENT_SECRET`];

    if (Boolean(clientId) !== Boolean(clientSecret)) {
        throw new Error(
            `${prefix}_CLIENT_ID and ${prefix}_CLIENT_SECRET must be set together`
        );
    }

    return clientId ? { clientId, clientSecret } : null;
}

// How many reverse proxies sit in front of this server (nginx, a load balancer...).
// LEARN: behind a proxy every request appears to come from the proxy's IP, so
// rate limits would punish everyone together, and `secure` cookies would break.
// Telling Express the exact number of proxy hops lets it read the real client IP
// from X-Forwarded-For. A bare `true` would trust a header ANY client can forge,
// so we accept only a number.
function parseTrustProxy(value) {
    if (value === undefined || value === "" || value === "0") return false;

    const hops = Number(value);

    if (!Number.isInteger(hops) || hops < 1 || hops > 10) {
        throw new Error("TRUST_PROXY must be a whole number of proxy hops (1-10), or unset");
    }

    return hops;
}

// Outgoing email (verification and password-reset links) through Gmail SMTP,
// the same setup as the price-alert project: EMAIL_USER + a Google App Password.
const emailUser = process.env.EMAIL_USER;
const emailPass = process.env.EMAIL_PASS;

if (Boolean(emailUser) !== Boolean(emailPass)) {
    throw new Error("EMAIL_USER and EMAIL_PASS must be set together");
}

const env = Object.freeze({
    PORT,
    TRUST_PROXY: parseTrustProxy(process.env.TRUST_PROXY),
    NODE_ENV: process.env.NODE_ENV || "development",
    isProduction: process.env.NODE_ENV === "production",
    PUBLIC_BASE_URL,
    google: providerCredentials("GOOGLE"),
    github: providerCredentials("GITHUB"),
    email: emailUser
        ? { user: emailUser, pass: emailPass, from: process.env.EMAIL_FROM || emailUser }
        : null,
});

export default env;
