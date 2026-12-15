// Prints a fresh RSA signing key formatted for the OIDC_SIGNING_KEY env var.
// Usage: npm run keys:generate   (never commit the output)
import { generateSigningKeyPem } from "../src/config/keys.js";

const pem = await generateSigningKeyPem();
console.log(`OIDC_SIGNING_KEY="${pem.trim().replace(/\n/g, "\\n")}"`);
