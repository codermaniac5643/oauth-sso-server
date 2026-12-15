import prisma from "../config/prisma.js";

// LEARN: each client may restrict which sign-in methods it accepts
// (allowedProviders = ["google"], ["password", "github"], ... ; empty = all).
// The login page shows only those, AND the server refuses the others, because
// hiding a button is not security.

export async function getPendingClient(req) {
    const pending = req.session.pendingAuthorization;

    if (!pending) {
        return null;
    }

    return prisma.oAuthClient.findUnique({
        where: { clientId: pending.clientId },
    });
}

export function methodAllowedForClient(client, method) {
    if (!client || client.allowedProviders.length === 0) {
        return true;
    }

    return client.allowedProviders.includes(method);
}
