/**
 * LEARN: Confidential clients prove who they are at /oauth/token (and /oauth/revoke)
 * with HTTP Basic auth: "Authorization: Basic base64(client_id:client_secret)".
 * RFC 6749 §2.3.1 defines this. Clients may alternatively send client_id and
 * client_secret in the form body, but never both at once.
 *
 * Returns: null (no header), { invalid: true } (malformed), or { clientId, clientSecret }.
 */
export function parseBasicAuthorization(header) {
    if (!header) return null;

    if (!header.startsWith("Basic ")) {
        return { invalid: true };
    }

    try {
        const decoded = Buffer.from(header.slice(6), "base64").toString("utf8");
        const separator = decoded.indexOf(":");

        if (separator < 1) return { invalid: true };

        return {
            clientId: decoded.slice(0, separator),
            clientSecret: decoded.slice(separator + 1),
        };
    } catch {
        return { invalid: true };
    }
}
