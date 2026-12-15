import env from "../config/env.js";
import { createGoogleProvider } from "./google.js";
import { createGithubProvider } from "./github.js";

/**
 * Registry of enabled login providers. A provider appears here only if its
 * credentials are configured, so an unconfigured provider has no route and no button.
 */
const providers = new Map();

if (env.google) {
    providers.set(
        "google",
        createGoogleProvider({
            ...env.google,
            redirectUri: `${env.PUBLIC_BASE_URL}/auth/google/callback`,
        })
    );
}

if (env.github) {
    providers.set(
        "github",
        createGithubProvider({
            ...env.github,
            redirectUri: `${env.PUBLIC_BASE_URL}/auth/github/callback`,
        })
    );
}

export const getProvider = (name) => providers.get(name);
export const listProviders = () => [...providers.values()];

// Tests swap in fakes; production code never calls this.
export function setProviderForTesting(name, provider) {
    if (provider) providers.set(name, provider);
    else providers.delete(name);
}
