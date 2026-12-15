/**
 * LEARN (a classic session race): express-session sends the response HEADERS
 * (including a redirect's Location) before the database write of the session has
 * finished. A fast client follows the redirect immediately, and the next request
 * can arrive before the session exists, so data we "just stored" appears to be gone.
 *
 * Rule: whenever you change the session and then redirect, wait for save() first.
 */
export function saveSession(req) {
    return new Promise((resolve, reject) => {
        req.session.save((error) => (error ? reject(error) : resolve()));
    });
}
