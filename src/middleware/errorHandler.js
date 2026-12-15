/**
 * LEARN: OAuth errors are JSON objects like { error: "invalid_request" }.
 * Unexpected failures must never leak stack traces or DB details to the client,
 * so we log them server-side and return a generic "server_error" (RFC 6749 §5.2).
 */
export function notFoundHandler(_req, res) {
    res.status(404).json({ error: "not_found" });
}

// Express recognises an error handler by its 4 arguments - keep all four.
// eslint-disable-next-line no-unused-vars
export function errorHandler(err, req, res, next) {
    if (res.headersSent) {
        return next(err);
    }

    // Malformed JSON / oversized body from express.json() / urlencoded().
    const status = err.status >= 400 && err.status < 500 ? err.status : 500;

    if (status === 500) {
        console.error(`[error] ${req.method} ${req.originalUrl}`, err);
    }

    return res.status(status).json({
        error: status === 500 ? "server_error" : "invalid_request",
    });
}
