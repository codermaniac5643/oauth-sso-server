/**
 * Run the example client:
 *   AUTH_SERVER_URL=http://localhost:3000 \
 *   CLIENT_ID=... CLIENT_SECRET=... \
 *   REDIRECT_URI=http://localhost:4000/callback \
 *   node examples/client-app/server.js
 *
 * Get CLIENT_ID / CLIENT_SECRET by registering the client (see docs/USING_THIS_FROM_OTHER_PROJECTS.md).
 */
import { createClientApp } from "./app.js";

const required = ["CLIENT_ID", "CLIENT_SECRET"];
const missing = required.filter((name) => !process.env[name]);

if (missing.length > 0) {
    console.error(`Missing environment variables: ${missing.join(", ")}`);
    process.exit(1);
}

const port = Number(process.env.PORT) || 4000;

const app = createClientApp({
    authServerUrl: process.env.AUTH_SERVER_URL || "http://localhost:3000",
    clientId: process.env.CLIENT_ID,
    clientSecret: process.env.CLIENT_SECRET,
    redirectUri: process.env.REDIRECT_URI || `http://localhost:${port}/callback`,
    sessionSecret: process.env.SESSION_SECRET,
});

app.listen(port, () => console.log(`Example client on http://localhost:${port}`));
