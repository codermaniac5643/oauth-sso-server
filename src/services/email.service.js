import nodemailer from "nodemailer";
import env from "../config/env.js";

/**
 * LEARN: this server sends email for two reasons only: "verify your address"
 * and "reset your password". Both are LINKS containing a random one-time token.
 * Whoever can read the mailbox can click the link, which is exactly why a click
 * is accepted as proof that the person controls that email address.
 *
 * Where mail goes:
 *   EMAIL_USER/EMAIL_PASS set  -> real Gmail SMTP (use a Google App Password)
 *   not set, development       -> printed to the console (so you can click the link)
 *   not set, test              -> kept in `outbox` so tests can read it
 *   not set, production        -> an error is logged and nothing is sent
 */
export const outbox = []; // test mode only

let transporter = null;

function getTransporter() {
    if (!transporter) {
        transporter = nodemailer.createTransport({
            service: "gmail",
            auth: { user: env.email.user, pass: env.email.pass },
        });
    }

    return transporter;
}

// Tests can swap the transport; pass null to restore the default.
export function setTransporterForTests(fake) {
    transporter = fake;
}

export async function sendMail({ to, subject, text, html }) {
    // Tests must NEVER send real mail, even when real credentials are in .env.
    if (process.env.NODE_ENV === "test" && !transporter) {
        outbox.push({ to, subject, text, html });
        return;
    }

    if (env.email || transporter) {
        await getTransporter().sendMail({
            from: `"Account" <${env.email?.from ?? "test@example.test"}>`,
            to, subject, text, html,
        });
        return;
    }

    if (!env.isProduction) {
        console.log(`\n[email:dev] To: ${to}\n[email:dev] Subject: ${subject}\n${text}\n`);
        return;
    }

    throw new Error("Email is not configured (set EMAIL_USER and EMAIL_PASS)");
}

/** Fire-and-forget: a mail problem must never break (or slow) the request. */
export function sendMailInBackground(message) {
    sendMail(message).catch((error) => {
        console.error(`[email] could not send "${message.subject}": ${error.message}`);
    });
}
