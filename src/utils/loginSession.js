/**
 * LEARN: the single place that turns "this person proved who they are" into a
 * browser session. If the account has two-step verification on, the session is
 * NOT logged in yet: it only holds `mfaPending` (who is halfway through) and the
 * user is sent to enter a code. Every sign-in method (password, Google, GitHub)
 * goes through here, so none of them can skip the second step.
 *
 * A fresh session id is issued each time (prevents session fixation).
 */
export const MFA_PENDING_MAX_AGE_MS = 10 * 60 * 1000;

export function startSession(req, { user, authMethod }, done) {
    const pendingAuthorization = req.session.pendingAuthorization;

    req.session.regenerate((error) => {
        if (error) return done(error);

        if (user.mfaEnabledAt) {
            req.session.mfaPending = { userId: user.id, authMethod, attempts: 0, createdAt: Date.now() };
        } else {
            req.session.userId = user.id;
            req.session.authMethod = authMethod;
        }

        req.session.pendingAuthorization = pendingAuthorization;

        req.session.save((saveError) => {
            if (saveError) return done(saveError);
            return done(null, { mfaRequired: Boolean(user.mfaEnabledAt), pendingAuthorization });
        });
    });
}
