import { timingSafeEqual } from "node:crypto";

export function requireAdmin(req, res, next) {
    const expected = process.env.ADMIN_API_KEY;
    const provided = req.get("x-admin-api-key");

    if (!expected || !provided) {
        return res.status(401).json({ error: "unauthorized" });
    }

    const expectedBuffer = Buffer.from(expected);
    const providedBuffer = Buffer.from(provided);

    if (
        expectedBuffer.length !== providedBuffer.length ||
        !timingSafeEqual(expectedBuffer, providedBuffer)
    ) {
        return res.status(401).json({ error: "unauthorized" });
    }

    next();
}