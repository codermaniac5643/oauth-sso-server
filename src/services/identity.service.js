import prisma from "../config/prisma.js";

/**
 * LEARN: turning "Google says this is account 1087…, email a@b.com" into
 * "this is OUR user X". The dangerous part is matching by email:
 *
 *   Attacker signs up on our site as victim@gmail.com with a password they choose
 *   (we never verified that mailbox). Later the real victim clicks "Sign in with
 *   Google". If we silently merged the two, the attacker would still hold the
 *   password to the victim's account.
 *
 * So we only auto-link when OUR user's email is already verified. Otherwise the
 * person must prove ownership by signing in with their password first, then
 * explicitly link Google while logged in ("link mode", linkUserId below).
 */
export class IdentityError extends Error {
    constructor(message, status = 403) {
        super(message);
        this.name = "IdentityError";
        this.status = status;
    }
}

async function touchIdentity(identity, profile) {
    return prisma.externalIdentity.update({
        where: { id: identity.id },
        data: {
            lastLoginAt: new Date(),
            email: profile.email,
            emailVerified: profile.emailVerified,
        },
    });
}

async function resolveOnce(profile, linkUserId) {
    const existing = await prisma.externalIdentity.findUnique({
        where: {
            provider_providerUserId: {
                provider: profile.provider,
                providerUserId: profile.providerUserId,
            },
        },
        include: { user: true },
    });

    // 1. We have seen this external account before.
    if (existing) {
        if (linkUserId && existing.userId !== linkUserId) {
            throw new IdentityError(
                "That account is already linked to a different user."
            );
        }

        await touchIdentity(existing, profile);
        return { user: existing.user, outcome: "login" };
    }

    // 2. A logged-in user explicitly links a new external account.
    if (linkUserId) {
        const user = await prisma.user.findUnique({ where: { id: linkUserId } });

        if (!user) {
            throw new IdentityError("Your session is no longer valid. Please sign in again.");
        }

        await prisma.externalIdentity.create({
            data: {
                userId: user.id,
                provider: profile.provider,
                providerUserId: profile.providerUserId,
                email: profile.email,
                emailVerified: profile.emailVerified,
                lastLoginAt: new Date(),
            },
        });

        // The provider vouches for this email: if it is the same email we hold,
        // it is now verified, which unlocks automatic linking later.
        if (profile.emailVerified && profile.email === user.email && !user.emailVerified) {
            const updated = await prisma.user.update({
                where: { id: user.id },
                data: { emailVerified: true },
            });
            return { user: updated, outcome: "linked" };
        }

        return { user, outcome: "linked" };
    }

    // From here on this is a sign-in with no existing link: we need a trustworthy email.
    if (!profile.email || !profile.emailVerified) {
        throw new IdentityError(
            "Your account has no verified email address, so we cannot sign you in with it."
        );
    }

    const sameEmail = await prisma.user.findUnique({ where: { email: profile.email } });

    // 3. An account with this email exists.
    if (sameEmail) {
        if (!sameEmail.emailVerified) {
            throw new IdentityError(
                "An account with this email already exists. Sign in with your password, " +
                "then link your external account from the account page."
            );
        }

        await prisma.externalIdentity.create({
            data: {
                userId: sameEmail.id,
                provider: profile.provider,
                providerUserId: profile.providerUserId,
                email: profile.email,
                emailVerified: true,
                lastLoginAt: new Date(),
            },
        });

        return { user: sameEmail, outcome: "linked" };
    }

    // 4. Brand-new person: create the user and the identity together.
    const user = await prisma.user.create({
        data: {
            email: profile.email,
            passwordHash: null,
            emailVerified: true,
            name: profile.name,
            avatarUrl: profile.avatarUrl,
            identities: {
                create: {
                    provider: profile.provider,
                    providerUserId: profile.providerUserId,
                    email: profile.email,
                    emailVerified: true,
                    lastLoginAt: new Date(),
                },
            },
        },
    });

    return { user, outcome: "created" };
}

export async function resolveUserFromProfile(profile, { linkUserId = null } = {}) {
    try {
        return await resolveOnce(profile, linkUserId);
    } catch (error) {
        // Two simultaneous first logins can race on the unique constraints.
        // Retrying once finds the row the other request just created.
        if (error.code === "P2002") {
            return resolveOnce(profile, linkUserId);
        }

        throw error;
    }
}
