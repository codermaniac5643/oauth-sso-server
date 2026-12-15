import { Router } from "express";
import { requireAdmin } from "../middleware/requireAdmin.js";
import { clearOriginCache } from "../middleware/cors.js";
import {
    ClientValidationError,
    getOAuthClient,
    listOAuthClients,
    registerOAuthClient,
    rotateClientSecret,
    setClientDisabled,
    updateOAuthClient,
} from "../services/oauthClient.service.js";

/**
 * LEARN: the admin API is how an operator manages which apps may use this
 * server. It is protected by the ADMIN_API_KEY header and is NOT meant for
 * browsers (no CORS) - call it from a script or your own admin tool.
 */
const oauthClientRoutes = Router();

oauthClientRoutes.use(requireAdmin);

function handleError(error, res, next) {
    if (error.code === "P2002") {
        return res.status(409).json({ error: "client_registration_conflict" });
    }

    if (error instanceof ClientValidationError) {
        return res.status(400).json({
            error: "invalid_client_registration",
            error_description: error.message,
        });
    }

    return next(error);
}

const notFound = (res) => res.status(404).json({ error: "client_not_found" });

oauthClientRoutes.post("/", async (req, res, next) => {
    try {
        const result = await registerOAuthClient(req.body ?? {});
        clearOriginCache();
        return res.status(201).json(result);
    } catch (error) {
        return handleError(error, res, next);
    }
});

oauthClientRoutes.get("/", async (_req, res, next) => {
    try {
        return res.json({ clients: await listOAuthClients() });
    } catch (error) {
        return next(error);
    }
});

oauthClientRoutes.get("/:clientId", async (req, res, next) => {
    try {
        const client = await getOAuthClient(req.params.clientId);
        return client ? res.json({ client }) : notFound(res);
    } catch (error) {
        return next(error);
    }
});

oauthClientRoutes.patch("/:clientId", async (req, res, next) => {
    try {
        const client = await updateOAuthClient(req.params.clientId, req.body);
        clearOriginCache();
        return client ? res.json({ client }) : notFound(res);
    } catch (error) {
        return handleError(error, res, next);
    }
});

oauthClientRoutes.post("/:clientId/rotate-secret", async (req, res, next) => {
    try {
        const result = await rotateClientSecret(req.params.clientId);
        return result ? res.json(result) : notFound(res);
    } catch (error) {
        return handleError(error, res, next);
    }
});

oauthClientRoutes.post("/:clientId/disable", async (req, res, next) => {
    try {
        const client = await setClientDisabled(req.params.clientId, true);
        clearOriginCache();
        return client ? res.json({ client }) : notFound(res);
    } catch (error) {
        return next(error);
    }
});

oauthClientRoutes.post("/:clientId/enable", async (req, res, next) => {
    try {
        const client = await setClientDisabled(req.params.clientId, false);
        clearOriginCache();
        return client ? res.json({ client }) : notFound(res);
    } catch (error) {
        return next(error);
    }
});

export default oauthClientRoutes;
