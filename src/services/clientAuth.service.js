import prisma from "../config/prisma.js";
import { parseBasicAuthorization } from "../utils/basicAuth.js";
import { verifyClientSecret } from "./clientSecret.service.js";

/**
 * LEARN (client authentication, RFC 6749 §2.3): before the token or revoke
 * endpoint does anything, it must know WHICH client is calling and, for
 * confidential clients, that the caller really holds the secret.
 *   - Confidential client (a server): must present client_secret.
 *   - Public client (browser/mobile app): has no secret; PKCE protects it.
 *
 * Returns { client } on success or { status, error, challenge? } on failure so
 * the caller can send the OAuth error response.
 */
export async function authenticateClient(req, realm) {
    const body = req.body ?? {};
    const basic = parseBasicAuthorization(req.get("authorization"));

    // Credentials must come from exactly one place: header OR body.
    if (
        basic?.invalid ||
        (basic && (body.client_id !== undefined || body.client_secret !== undefined))
    ) {
        return { status: 400, error: "invalid_request" };
    }

    const clientId = basic ? basic.clientId : body.client_id;
    const clientSecret = basic ? basic.clientSecret : body.client_secret;

    if (typeof clientId !== "string" || !clientId) {
        return { status: 401, error: "invalid_client" };
    }

    const client = await prisma.oAuthClient.findUnique({ where: { clientId } });

    // A disabled client behaves exactly like an unknown one.
    if (!client || client.disabledAt) {
        return { status: 401, error: "invalid_client" };
    }

    if (client.isConfidential) {
        const valid =
            typeof clientSecret === "string" &&
            client.clientSecretHash &&
            (await verifyClientSecret(clientSecret, client.clientSecretHash));

        if (!valid) {
            return {
                status: 401,
                error: "invalid_client",
                challenge: `Basic realm="${realm}"`,
            };
        }
    } else if (basic || clientSecret !== undefined) {
        // A public client has no secret, so sending one is an error.
        return { status: 401, error: "invalid_client" };
    }

    return { client };
}
