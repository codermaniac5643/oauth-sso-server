import { Router } from "express";
import { requireAccessToken } from "../middleware/requireAccessToken.js";

const resourceRoutes = Router();

resourceRoutes.get("/me", requireAccessToken(["profile"]), (req, res) => {
    const user = req.authUser;

    if (!user) {
        return res.status(401).json({
            error: "invalid_token",
        });
    }

    const response = {
        id: user.id,
        createdAt: user.createdAt,
    };

    // Only expose the email when the token includes the email scope.
    if (req.auth.scopes.includes("email")) {
        response.email = user.email;
    }

    return res.json(response);
});

export default resourceRoutes;